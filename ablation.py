"""Test the packet-size explanation: retrain without any size measurement.

The measurements to remove were fixed by name before the first run. The two
tree models are retrained on the same rows and split with the settings
train.py chose (no re-tuning). Naive Bayes is left out: it was already
unreliable on the benchmark.
"""

import argparse
import json
import re
from pathlib import Path

import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.tree import DecisionTreeClassifier

from detect import load_flows, load_hosts, to_features
from train import SEED, clean_data, evaluate, load_data, split_data

SIZE = re.compile(r"Packet Length|Length of|Segment Size|Packet Size|Header Length|"
                  r"Bytes|min_seg_size", re.IGNORECASE)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("data", help="Folder with the CIC-IDS2017 CSV files")
    parser.add_argument("labs", nargs="+", help="One or more lab run folders")
    parser.add_argument("--models", default="models_ablation")
    parser.add_argument("--results", default="results")
    args = parser.parse_args()
    Path(args.models).mkdir(parents=True, exist_ok=True)

    # Clean and split first, so the rows are the same as in train.py.
    features, labels, _ = clean_data(load_data(args.data))
    train, _, test = split_data(features, labels)
    names = list(features.columns)
    removed = [name for name in names if SIZE.search(name)]
    kept = [name for name in names if name not in removed]
    print(f"Removed {len(removed)}: {removed}\nKept {len(kept)}: {kept}")

    models = {
        "DecisionTree": DecisionTreeClassifier(max_depth=None, random_state=SEED),
        "RandomForest": RandomForestClassifier(n_estimators=100, max_depth=20,
                                               n_jobs=-1, random_state=SEED),
    }
    summary = {"removed": removed, "kept": kept, "models": {}}
    for name, model in models.items():
        model.fit(train[0][kept], train[1])
        joblib.dump(model, Path(args.models, f"{name}.joblib"), compress=3)
        result = {"benchmark": evaluate(test[1], model.predict(test[0][kept])),
                  "labs": []}
        for lab in map(Path, args.labs):
            flows = load_flows(lab / "flows", load_hosts(lab / "hosts.csv")["attacker"])
            measured = to_features(flows, names)[kept]
            usable = measured.notna().all(axis=1)
            result["labs"].append(evaluate(flows.loc[usable, "Truth"],
                                           model.predict(measured[usable])))
        summary["models"][name] = result
        for where, scores in [("benchmark", result["benchmark"])] + [
                (f"lab run {i}", r) for i, r in enumerate(result["labs"], 1)]:
            print(name, where, scores["confusion_matrix"])
    Path(args.results, "ablation.json").write_text(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
