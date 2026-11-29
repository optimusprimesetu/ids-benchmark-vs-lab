"""Show how the models decide about one lab connection.

The connection is the first slowloris flow whose server reply size equals the
median of all slowloris flows. It prints the yes/no questions the Decision
Tree asks about it and how the trees of the Random Forest vote.
"""

import argparse
from pathlib import Path

import joblib

from detect import load_flows, load_hosts, to_features


def pick_flow(lab):
    """One typical slowloris connection, chosen by a fixed rule."""
    flows = load_flows(lab / "flows", load_hosts(lab / "hosts.csv")["attacker"])
    dos = flows[flows["Truth"] == "DoS"]
    size = dos["Bwd Packet Length Mean"]
    distance = (size - size.median()).abs()
    nearest = dos[distance == distance.min()]
    return nearest.sort_values(["Timestamp", "Src Port"]).head(1)


def tree_questions(model, row):
    """The questions on the path through the tree: (measurement, limit, value)."""
    tree = model.tree_
    values = row.to_numpy()[0]
    steps = []
    for node in model.decision_path(row).indices:
        column = tree.feature[node]
        if tree.children_left[node] != -1:   # a leaf asks nothing
            steps.append((row.columns[column], float(tree.threshold[node]),
                          float(values[column])))
    return steps


def forest_votes(model, row):
    """How many of the forest's trees choose each class."""
    votes = {str(name): 0 for name in model.classes_}
    for tree in model.estimators_:
        choice = int(tree.predict(row.to_numpy())[0])
        votes[str(model.classes_[choice])] += 1
    return votes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("lab", help="Output folder of lab/run_lab.sh")
    parser.add_argument("--models", default="models")
    args = parser.parse_args()
    flow = pick_flow(Path(args.lab))
    print(flow[["Timestamp", "Src IP", "Dst IP", "Dst Port"]].to_string(index=False))

    bundle = joblib.load(Path(args.models, "DecisionTree.joblib"))
    row = to_features(flow, bundle["features"])
    print("\nDecision Tree questions:")
    for number, (name, limit, value) in enumerate(
            tree_questions(bundle["model"], row), 1):
        answer = "yes" if value <= limit else "no"
        print(f"{number:>3}. Is {name} <= {limit:,.2f}?  it is {value:,.2f}: {answer}")
    print("Answer:", bundle["model"].predict(row)[0])

    forest = joblib.load(Path(args.models, "RandomForest.joblib"))["model"]
    print("\nRandom Forest votes:", forest_votes(forest, row))
    print("Answer:", forest.predict(row)[0])


if __name__ == "__main__":
    main()
