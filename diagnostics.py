"""Checks added after the lab results were known, to understand them.

1. Many "denial of service" flows are leftover pieces (no SYN and no reply
   bytes) of a connection whose first part is a separate flow. Count the two
   kinds separately.
2. The benchmark's port-scan rows carry a different TCP flag pattern from our
   lab's. Write that pattern into ALL lab flows and see who is then called a
   port scan.
Neither changes the detector or its results.
"""

import argparse
import json
from pathlib import Path

import joblib
import pandas as pd

from detect import load_flows, load_hosts, to_features
from train import CLASSES

FLAGS = ["FIN Flag Count", "SYN Flag Count", "RST Flag Count",
         "PSH Flag Count", "ACK Flag Count"]


def leftover_pieces(features):
    """Flows that hold only the tail of a connection."""
    return (features["SYN Flag Count"] == 0) & (features["Total Length of Bwd Packets"] == 0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("data", help="Folder with the CIC-IDS2017 CSV files")
    parser.add_argument("labs", nargs="+", help="Lab run folders")
    parser.add_argument("--models", default="models")
    parser.add_argument("--ablation-models", default="models_ablation")
    parser.add_argument("--results", default="results")
    args = parser.parse_args()

    bench = pd.concat(pd.read_csv(p, low_memory=False).rename(columns=str.strip)
                      for p in sorted(Path(args.data).glob("*.csv")))
    usual = bench[bench["Label"] == "PortScan"][FLAGS].mode().iloc[0].astype(int)
    slowloris = bench[bench["Label"] == "DoS slowloris"]
    summary = {"benchmark_port_scan_rows_before_cleaning": int((bench["Label"] == "PortScan").sum()),
               "benchmark_port_scan_flags": usual.to_dict(),
               "benchmark_slowloris_median_reply_size": float(slowloris["Bwd Packet Length Mean"].median()),
               "runs": []}

    for lab in map(Path, args.labs):
        hosts = load_hosts(lab / "hosts.csv")
        flows = load_flows(lab / "flows", hosts["attacker"])
        dos = flows["Truth"] == "DoS"
        host_address = hosts["victim"].rsplit(".", 1)[0] + ".1"
        run = {"host_address_flows": int(((flows["Src IP"] == host_address)
                                          | (flows["Dst IP"] == host_address)).sum()),
               "dos": {}, "port_scan_flags": {}}
        for group, folder in (("all measurements", args.models),
                              ("without sizes", args.ablation_models)):
            for path in sorted(Path(folder).glob("*.joblib")):
                full = joblib.load(Path(args.models, path.name))
                everything = to_features(flows, full["features"])
                pieces = leftover_pieces(everything)
                if group == "all measurements":
                    model, used = full["model"], full["features"]
                else:  # ablation.py saves the bare model; its columns are in ablation.json
                    model = joblib.load(path)
                    used = json.loads(Path(args.results, "ablation.json").read_text())["kept"]
                predicted = pd.Series(model.predict(everything[used]), index=flows.index)
                run["dos"].setdefault(group, {})[path.stem] = {
                    "connections": int((dos & ~pieces).sum()),
                    "connections_caught": int((dos & ~pieces & (predicted == "DoS")).sum()),
                    "pieces": int((dos & pieces).sum()),
                    "pieces_caught": int((dos & pieces & (predicted == "DoS")).sum())}
                if group == "all measurements":
                    changed = everything.copy()
                    for name in FLAGS:
                        changed[name] = int(usual[name])
                    after = pd.Series(model.predict(changed), index=flows.index)
                    run["port_scan_flags"][path.stem] = {
                        truth: {"flows": int((flows["Truth"] == truth).sum()),
                                "called_port_scan_before": int(((flows["Truth"] == truth) & (predicted == "PortScan")).sum()),
                                "called_port_scan_after": int(((flows["Truth"] == truth) & (after == "PortScan")).sum())}
                        for truth in CLASSES}
        summary["runs"].append(run)

    Path(args.results, "diagnostics.json").write_text(json.dumps(summary, indent=2))
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
