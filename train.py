"""Train on the public Kaggle corpus and produce a reproducible evaluation bundle."""
import argparse
import json
import os
from pathlib import Path
import platform
import time
import threading
import joblib
import numpy as np
import pandas as pd
import psutil
import sklearn
import torch
import xgboost
from sklearn.metrics import average_precision_score, classification_report, confusion_matrix

from dataset import read_data, split, histogram, HELD, HANDLE, fingerprint
from detector import Hybrid, NAMES


def metrics(y, risk, threshold):
    pred = risk >= threshold
    tn, fp, fn, tp = map(int, confusion_matrix(y, pred, labels=[0, 1]).ravel())
    return dict(tn=tn, fp=fp, fn=fn, tp=tp, precision=tp/max(1, tp+fp),
                recall=tp/max(1, tp+fn), f1=2*tp/max(1, 2*tp+fp+fn),
                fpr=fp/max(1, fp+tn), ap=float(average_precision_score(y, risk)))


def evaluate(model, test):
    start = time.perf_counter()
    preds = [model.predict(test.iloc[i:i+8192]) for i in range(0, len(test), 8192)]
    elapsed = time.perf_counter() - start
    scores = np.concatenate([p[0] for p in preds])
    classes = np.concatenate([p[1] for p in preds])
    if not np.isfinite(scores).all() or scores.min() < 0 or scores.max() > 1:
        raise ValueError("Invalid scores")
    truth = test.label.to_numpy()
    held = test.attack_cat.isin(model.held).to_numpy()
    results = {}
    for key, mask in {"all": np.ones(len(test), dtype=bool), "known": ~held,
                      "unseen": held | (truth == 0)}.items():
        results[key] = {name: metrics(truth[mask], scores[mask, j], model.thresholds[j])
                        for j, name in enumerate(NAMES)}
    families = {}
    for family in sorted(set(test.attack_cat.unique()) - {"Normal"}):
        mask = test.attack_cat.eq(family).to_numpy()
        detected = (scores[mask] >= model.thresholds).sum(axis=0)
        families[family] = {"n": int(mask.sum()), "detected": dict(zip(NAMES, map(int, detected)))}
    latencies = []
    sample = test.sample(n=min(len(test), 105), random_state=model.seed)
    for i in range(len(sample)):
        row = sample.iloc[[i]]
        t = time.perf_counter()
        model.predict(row)
        latencies.append((time.perf_counter()-t)*1000)
    delays = latencies[5:] or latencies
    timing = {"batch_size": 8192, "test_prediction_s": elapsed,
              "events_per_s": len(test) / elapsed, "single_n": len(delays),
              "single_p50_ms": float(np.median(delays)),
              "single_p95_ms": float(np.percentile(delays, 95))}
    known = classification_report(test.attack_cat.to_numpy()[~held], classes[~held],
                                  output_dict=True, zero_division=0)
    return {"metrics": results, "families": families, "inference": timing,
            "xgboost_known_classification": known}


def report_markdown(r):
    lines = ["# Hybrid SIEM evaluation", "", "Kaggle " + r["dataset"] +
             ". Held out " + " and ".join(r["held_out"]) + ".", "",
             "The known and unseen panels each use the same benign test flows. "
             "The combined panel counts each flow once.", "",
             "| Test set | Model | Precision | Recall | F1 | FPR | AP | FP | FN |",
             "|---|---|---:|---:|---:|---:|---:|---:|---:|"]
    for split_name, scores in r["metrics"].items():
        for name, m in scores.items():
            lines.append(f"| {split_name} | {name} | {m['precision']:.4f} | {m['recall']:.4f} "
                         f"| {m['f1']:.4f} | {m['fpr']:.5f} | {m['ap']:.4f} | {m['fp']} | {m['fn']} |")
    lines += ["", "## Attack flows detected", "",
              "| Family | Total | XGBoost | Isolation Forest | GraphSAGE | Ensemble |",
              "|---|---:|---:|---:|---:|---:|"]
    for name, row in r["families"].items():
        lines.append(f"| {name} | {row['n']} | " +
                     " | ".join(str(row["detected"][k]) for k in NAMES) + " |")
    t = r["inference"]
    lines += ["", "## Performance", "",
              f"Model fitting and selection took {sum(r['training_s'].values()):.1f} seconds. "
              f"Batch scoring processed {t['events_per_s']:,.0f} events/s. "
              f"Single-event median latency was {t['single_p50_ms']:.2f} ms "
              f"and p95 was {t['single_p95_ms']:.2f} ms. These exclude HTTP, storage and indexing.",
              "", "The classification field can name only classes seen during fitting. "
              "Detection of a held-out flow means that it crossed the binary alert threshold. "
              "This split tests new families in a familiar lab network. It does not measure "
              "performance on a new organization or in a future time window.", ""]
    return "\n".join(lines)


def run(args):
    torch.set_num_threads(2)
    start = time.perf_counter()
    process = psutil.Process()
    rss, stop = [], threading.Event()

    def monitor():
        while not stop.is_set():
            rss.append(process.memory_info().rss)
            stop.wait(.2)

    threading.Thread(target=monitor, daemon=True).start()
    d, audit = read_data(args.data)
    p = split(d, args.hold)
    audit["partitions"] = {k: histogram(d.iloc[v]) for k, v in p.items()}
    print("Partition rows", {k: len(v) for k, v in p.items()})
    model = Hybrid(args.seed, args.budget)
    model.held = tuple(args.hold)
    model.fit(d, p)
    print("Fit seconds", model.seconds, "weights", model.weights)
    r = evaluate(model, d.iloc[p["test"]])
    stop.set()
    cpu = process.cpu_times()
    env = {"python": platform.python_version(), "os": platform.system(),
           "numpy": np.__version__, "sklearn": sklearn.__version__,
           "pandas": pd.__version__, "torch": torch.__version__, "xgboost": xgboost.__version__,
           "logical_cpus": psutil.cpu_count(), "peak_sampled_rss_mib": max(rss)/2**20,
           "process_cpu_s": cpu.user + cpu.system, "total_wall_s": time.perf_counter()-start}
    r.update(dataset=HANDLE + "/versions/1", seed=args.seed, held_out=args.hold,
             commit=os.environ.get("GITHUB_SHA", "local"), data=audit, resources=env,
             validation_fpr_budget=args.budget, training_s=model.seconds,
             weights=dict(zip(NAMES, model.weights)), validation_f1=dict(zip(NAMES, model.validation_f1)),
             thresholds=dict(zip(NAMES, model.thresholds)), graph=model.graph.summary,
             score_min=model.scale.data_min_.tolist(), score_max=model.scale.data_max_.tolist())
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, out / "model.joblib", compress=3)
    loaded = joblib.load(out / "model.joblib")
    batch = d.iloc[p["test"][:64]]
    np.testing.assert_allclose(loaded.predict(batch)[0], model.predict(batch)[0], atol=1e-6)
    r["model_sha256"] = fingerprint(out / "model.joblib")
    (out / "metrics.json").write_text(json.dumps(r, indent=2, allow_nan=False), encoding="utf8")
    md = report_markdown(r)
    (out / "RESULTS.md").write_text(md, encoding="utf8")
    print(md)
    print("EVALUATION_JSON=" + json.dumps(r, separators=(",", ":"), allow_nan=False))
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf8") as stream:
            stream.write(md)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--data", help="Local folder containing all four verified raw CSVs")
    parser.add_argument("--out", default="artifacts")
    parser.add_argument("--hold", nargs="+", default=list(HELD))
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--budget", type=float, default=.01)
    opts = parser.parse_args()
    if not 0 < opts.budget < 1:
        parser.error("--budget must be between zero and one")
    run(opts)
