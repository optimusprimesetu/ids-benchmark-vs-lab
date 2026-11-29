# ML intrusion detection: benchmark versus lab

Do Decision Tree, Naive Bayes and Random Forest models trained on CIC-IDS2017 still work on traffic from
another network? Module project, Automating Security Practice, SETU Carlow.

| File | Purpose |
|---|---|
| `train.py` | clean CIC-IDS2017, split 60/20/20, tune, train and score the three models |
| `same_attacks.py` | benchmark recall per original attack tool |
| `lab/run_lab.sh` | isolated Docker lab: record normal traffic, nmap, slowloris and Hydra, extract flows |
| `detect.py` | classify the lab flows, write alert logs and score the models |
| `threshold_ips.py` | threshold and rate-limit rules from the module lectures, on the same flows |
| `ablation.py` | retrain without any size measurement, to test one explanation |
| `explain.py` | show the questions and votes behind one decision |
| `diagnostics.py` | checks added after the results: leftover flow pieces, and the TCP flag difference |
| `baseline.py` | first single-day Decision Tree experiment |
| `results/` | metrics, figures, alert logs and the recorded lab flows |

## Run

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
# From MachineLearningCSV.zip (https://www.unb.ca/cic/datasets/ids-2017.html) put the Tuesday, Wednesday
# and Friday-Afternoon-PortScan CSV files into data/
python train.py data
python same_attacks.py data
python detect.py results/lab          # uses the recorded flows, no Docker needed
python threshold_ips.py results/lab   # prints block commands, never runs them
python ablation.py <data folder> results/lab results/run2
python diagnostics.py <data folder> results/lab results/run2
# results/run2 holds a second independent lab run (same script, same models)
```

To record new lab traffic (needs Docker, takes about 10 minutes): `lab/run_lab.sh lab_output`, then
`python detect.py lab_output --results lab_output/results`. A new recording gives different numbers.

The lab network is created with `--internal`, so it has no route to the internet. Only run the attack tools
against machines you own.

Flow features come from [CICFlowMeter](https://github.com/ahlashkari/CICFlowMeter), commit `98a5eba`.

Dataset: I. Sharafaldin, A. Habibi Lashkari, A. A. Ghorbani, "Toward Generating a New Intrusion Detection
Dataset and Intrusion Traffic Characterization", ICISSP 2018.
