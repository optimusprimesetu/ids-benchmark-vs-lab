"""Train and evaluate three intrusion detection models on CIC-IDS2017."""

import argparse
import json
from pathlib import Path

import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import ConfusionMatrixDisplay, confusion_matrix, f1_score
from sklearn.model_selection import train_test_split
from sklearn.naive_bayes import GaussianNB
from sklearn.tree import DecisionTreeClassifier

SEED = 42
CLASSES = ["BENIGN", "PortScan", "DoS", "BruteForce"]
LABEL_GROUPS = {
    "BENIGN": "BENIGN",
    "PortScan": "PortScan",
    "DoS Hulk": "DoS",
    "DoS GoldenEye": "DoS",
    "DoS slowloris": "DoS",
    "DoS Slowhttptest": "DoS",
    "FTP-Patator": "BruteForce",
    "SSH-Patator": "BruteForce",
}
# Ports would let a model memorise the test network. The second
# "Fwd Header Length" column is a copy of the first one.
DROP_COLUMNS = ["Destination Port", "Fwd Header Length.1"]


def load_data(folder):
    """Read every CSV in the folder into one table."""
    frames = []
    for path in sorted(Path(folder).glob("*.csv")):
        frame = pd.read_csv(path, low_memory=False)
        frame.columns = frame.columns.str.strip()
        print(f"Read {len(frame):>8,} rows from {path.name}")
        frames.append(frame)
    if not frames:
        raise SystemExit(f"No CSV files found in {folder}")
    return pd.concat(frames, ignore_index=True)


def clean_data(data):
    """Group labels, remove unusable columns, bad rows and duplicates."""
    data = data.drop(columns=DROP_COLUMNS, errors="ignore")
    data["Label"] = data["Label"].str.strip().map(LABEL_GROUPS)
    unmapped = data["Label"].isna().sum()
    data = data.dropna(subset=["Label"]).replace([np.inf, -np.inf], np.nan)
    complete = data.dropna()
    unique = complete.drop_duplicates()
    stats = {
        "rows_outside_four_classes": int(unmapped),
        "rows_with_missing_or_infinite_values": int(len(data) - len(complete)),
        "duplicate_rows": int(len(complete) - len(unique)),
        "rows_kept": int(len(unique)),
        "class_counts": unique["Label"].value_counts().to_dict(),
    }
    print(json.dumps(stats, indent=2))
    return unique.drop(columns="Label"), unique["Label"], stats


def split_data(features, labels):
    """Split 60% train, 20% validation, 20% test with equal class shares."""
    x_train, x_rest, y_train, y_rest = train_test_split(
        features, labels, test_size=0.4, stratify=labels, random_state=SEED)
    x_val, x_test, y_val, y_test = train_test_split(
        x_rest, y_rest, test_size=0.5, stratify=y_rest, random_state=SEED)
    return (x_train, y_train), (x_val, y_val), (x_test, y_test)


def candidate_models():
    """A few settings per algorithm; the validation set picks one."""
    return {
        "DecisionTree": [
            DecisionTreeClassifier(max_depth=depth, random_state=SEED)
            for depth in (5, 10, 20, None)],
        "NaiveBayes": [
            GaussianNB(var_smoothing=value) for value in (1e-9, 1e-7, 1e-5)],
        "RandomForest": [
            RandomForestClassifier(n_estimators=trees, max_depth=depth,
                                   n_jobs=-1, random_state=SEED)
            for trees in (50, 100) for depth in (10, 20)],
    }


def tune(candidates, train, validation):
    """Return the candidate with the best macro F1 on the validation set."""
    best_model, best_score = None, -1.0
    for model in candidates:
        model.fit(*train)
        score = f1_score(validation[1], model.predict(validation[0]),
                         labels=CLASSES, average="macro", zero_division=0)
        if score > best_score:
            best_model, best_score = model, score
    return best_model, best_score


def evaluate(truth, predictions):
    """Per-class precision, recall, F1 and false-positive rate."""
    matrix = confusion_matrix(truth, predictions, labels=CLASSES)
    total = matrix.sum()
    report = {}
    for index, name in enumerate(CLASSES):
        tp = matrix[index, index]
        fp = matrix[:, index].sum() - tp
        fn = matrix[index, :].sum() - tp
        tn = total - tp - fp - fn
        precision = tp / (tp + fp) if tp + fp else 0.0
        recall = tp / (tp + fn) if tp + fn else 0.0
        both = precision + recall
        report[name] = {
            "precision": float(precision),
            "recall": float(recall),
            "f1": float(2 * precision * recall / both) if both else 0.0,
            "false_positive_rate": float(fp / (fp + tn)) if fp + tn else 0.0,
            "support": int(tp + fn),
        }
    return {"per_class": report, "confusion_matrix": matrix.tolist(),
            "accuracy": float(np.trace(matrix) / total) if total else 0.0}


def describe_features(model, train):
    """The ten features the forest relies on most, with typical class values."""
    features, labels = train
    importance = pd.Series(model.feature_importances_, index=features.columns)
    top = importance.nlargest(10)
    medians = features[top.index].groupby(labels).median()
    return [{"feature": name, "importance": float(value),
             "median": {label: float(medians.loc[label, name])
                        for label in CLASSES}}
            for name, value in top.items()]


def plot_confusion(results, path, title):
    """One confusion matrix per model, coloured by share of the true class."""
    figure, axes = plt.subplots(1, len(results), figsize=(5 * len(results), 4.6))
    for axis, (name, result) in zip(axes, results.items()):
        matrix = np.array(result["confusion_matrix"])
        shares = matrix / np.maximum(matrix.sum(axis=1, keepdims=True), 1)
        ConfusionMatrixDisplay(shares, display_labels=CLASSES).plot(
            ax=axis, cmap="Blues", values_format=".2f", colorbar=False,
            im_kw={"vmin": 0, "vmax": 1})
        axis.set_title(name)
        axis.tick_params(axis="x", rotation=35)
    figure.suptitle(title)
    figure.tight_layout()
    figure.savefig(path, dpi=160)
    plt.close(figure)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("data", help="Folder with the CIC-IDS2017 CSV files")
    parser.add_argument("--models", default="models",
                        help="Folder for the trained models")
    parser.add_argument("--results", default="results",
                        help="Folder for metrics and figures")
    args = parser.parse_args()
    models_dir, results_dir = Path(args.models), Path(args.results)
    models_dir.mkdir(parents=True, exist_ok=True)
    results_dir.mkdir(parents=True, exist_ok=True)

    features, labels, stats = clean_data(load_data(args.data))
    train, validation, test = split_data(features, labels)
    summary = {"data": stats, "features": list(features.columns),
               "split": {"train": len(train[1]), "validation": len(validation[1]),
                         "test": len(test[1])},
               "models": {}}

    for name, candidates in candidate_models().items():
        model, score = tune(candidates, train, validation)
        result = evaluate(test[1], model.predict(test[0]))
        result["validation_macro_f1"] = float(score)
        result["chosen_settings"] = {
            key: model.get_params()[key]
            for key in ("max_depth", "n_estimators", "var_smoothing")
            if key in model.get_params()}
        summary["models"][name] = result
        if name == "RandomForest":
            summary["top_features"] = describe_features(model, train)
        joblib.dump({"model": model, "features": list(features.columns)},
                    models_dir / f"{name}.joblib", compress=3)
        print(f"\n{name} {result['chosen_settings']}")
        print(pd.DataFrame(result["per_class"]).T.to_string(float_format="%.4f"))

    (results_dir / "benchmark.json").write_text(json.dumps(summary, indent=2))
    plot_confusion(summary["models"], results_dir / "benchmark_confusion.png",
                   "Benchmark test set (share of each true class)")


if __name__ == "__main__":
    main()
