"""Training a Decision Tree on Tuesday CIC-IDS2017 CSV"""

import argparse

import numpy as np
import pandas as pd
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import train_test_split
from sklearn.tree import DecisionTreeClassifier


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv", help="Path to CSV")
    parser.add_argument("--depth", type=int, default=5)
    args = parser.parse_args()

    # 1. Each row describes a network flow. Label is the answer to predict.
    # data = pd.read_csv(args.csv, encoding="utf-8-sig", low_memory=False)
    data = pd.read_csv(args.csv)
    data.columns = data.columns.str.strip()

    if "Label" not in data.columns:
        parser.error("The CSV must contain a Label column.")

    data = data.dropna(subset=["Label"])
    data["Label"] = data["Label"].astype(str).str.strip()

    # 2. Use numeric flow measurements, excluding identifiers if present.
    identifiers = ["Flow ID", "Source IP", "Destination IP", "Timestamp"]
    X = data.drop(columns=["Label", *identifiers], errors="ignore")
    X = X.apply(pd.to_numeric, errors="coerce")
    X = X.replace([np.inf, -np.inf], np.nan)
    
    # For this first exercise, discard incomplete rows and exact duplicates.
    clean = X.assign(Label=data["Label"]).dropna().drop_duplicates()
    clean = clean[clean["Label"] != ""]
    print(f"Loaded {len(data):,} rows; retained {len(clean):,} clean unique rows.")
    print("Available labels:\n", clean["Label"].value_counts(), "\n")
    if clean["Label"].nunique() < 2 or clean["Label"].value_counts().min() < 5:
        parser.error("Choose a CSV with at least two labels and five rows per label.")

    # clean = X

    # 3. Keep a proportional random sample, not just the first rows of the day.
    if len(clean) > 20000:
        clean, _ = train_test_split(
            clean, train_size=20000, stratify=clean["Label"], random_state=42
        )
    X = clean.drop(columns="Label")
    y = clean["Label"]
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, stratify=y, random_state=42
    )

    # 4. Learn using only the training rows, then predict unseen test rows.
    model = DecisionTreeClassifier(max_depth=args.depth, random_state=42)
    model.fit(X_train, y_train)
    predictions = model.predict(X_test)

    # 5. Recall measures attacks found; precision measures correct alerts.
    print(f"Training rows: {len(X_train):,}; test rows: {len(X_test):,}")
    print(classification_report(y_test, predictions, digits=4, zero_division=0))
    labels = model.classes_
    print("Confusion matrix: rows = actual; columns = predicted")
    print(pd.DataFrame(confusion_matrix(y_test, predictions, labels=labels),
                       index=labels, columns=labels))
    benign = y_test == "BENIGN"
    if benign.any():
        print(f"Benign traffic flagged as attack: {(predictions[benign] != 'BENIGN').mean():.4%}")
    print("\nLearning baseline only: this does not measure performance on a new network.")


if __name__ == "__main__":
    main()
