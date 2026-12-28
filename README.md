# Hybrid ML SIEM for real-time cyber threat detection

This dissertation implementation scores network flows with XGBoost, Isolation Forest and a two-layer GraphSAGE network. A local analyst console shows each decision, its evidence and the held-out evaluation. The optional Elastic stack adds indexing, search and a Kibana dashboard. This branch runs independently of the [original case study](https://github.com/else715/ai-siem-analyst/tree/main).

[Project ZIP with trained model](https://github.com/else715/ai-siem-analyst/actions/runs/52329264613/artifacts/18064926262) · [Verified results](https://github.com/else715/ai-siem-analyst/blob/mtech-hybrid-siem/experiments/PACKAGE.md) · [Screenshots](https://github.com/else715/ai-siem-analyst/actions/runs/52329264613/artifacts/18064616858) · [All three CI jobs](https://github.com/else715/ai-siem-analyst/actions/runs/52329264613)

The linked package passed the Linux, Windows and Elastic checks. The ZIP and screenshots are scheduled to expire on 28 March 2027. Source and recorded evaluation results remain in this branch.

## Run the project on Windows

1. Install [64-bit Python 3.11](https://www.python.org/downloads/windows/). No GPU is required.
2. On the [Actions page](https://github.com/else715/ai-siem-analyst/actions?query=branch%3Amtech-hybrid-siem), open a successful full experiment and download **Hybrid-SIEM-project** from Artifacts. Sign in to GitHub if requested. Extract the ZIP to a short path such as `C:\HybridSIEM`.
3. Double-click **Start.cmd**. It creates a local `.venv` and installs the dependencies. The first launch needs internet access. When the API is ready, open [the console](http://127.0.0.1:8000).
4. Choose **Load 3 demo flows**, select a row and inspect the contributions. The three synthetic examples demonstrate the UI only. Select **Evaluation** for the measured Kaggle results. Press Ctrl+C in the console window to stop.

If the artifact has expired, [download the branch source](https://github.com/else715/ai-siem-analyst/archive/refs/heads/mtech-hybrid-siem.zip) and follow the same steps. Without a model, the launcher retrieves the Kaggle dataset and trains before opening the console. Use `Start.cmd --retrain` to replace local model outputs. Only load joblib files from a trusted run. The checksum detects mismatched files, but cannot authenticate a package received from another source.

On Linux with Python 3.11, run `python3.11 launch.py`. For manual installation, create and activate a Python 3.11 virtual environment and run these commands from the project root.

```bash
python -m pip install -r requirements.txt
python -m pip install -r requirements-cpu.txt
python train.py
python -m unittest -v
python -m uvicorn app:app --host 127.0.0.1 --port 8000
```

## Which numbers should I use?

The console reads the model-specific measurements in `artifacts/metrics.json`. Use the adjacent `artifacts/RESULTS.md` for that model. Each training run records its source commit and model digest. Repeated CPU fits can change tree splits or graph scores and select a different weight combination when validation results are close. Preserve each model and report as a pair.

The [initial experiment](experiments/RESULTS.md) is a fixed reference. A [second, independently trained package](https://github.com/else715/ai-siem-analyst/actions/runs/52327262993/job/161836888575) used the same split and seed. Its validation search chose 0.8/0.1/0.1 instead of 0.7/0.1/0.2, with overall F1 of 92.58% and withheld recall of 87.12%. Both runs reduced false positives relative to their respective XGBoost baselines at the cost of more misses. They reuse one test set and do not constitute independent external validation.

## Reference experiment

The [recorded training run](https://github.com/else715/ai-siem-analyst/actions/runs/52325306122) used four verified raw exports of [UNSW-NB15 on Kaggle](https://www.kaggle.com/datasets/mrwellsdavid/unsw-nb15). After deduplication there were 1,313,731 training flows, 304,932 validation flows and 413,011 test flows. Backdoors and Shellcode appear only in testing. See the [complete results](experiments/RESULTS.md), [machine-readable measurements](experiments/reference.json) and [experimental protocol](METHODOLOGY.md).

| Detector | Precision | Recall | F1 | False positive rate | Recall on held-out families |
|---|---:|---:|---:|---:|---:|
| XGBoost | 93.24% | 91.99% | 92.61% | 0.488% | 87.91% |
| Isolation Forest | 73.83% | 32.71% | 45.33% | 0.848% | 30.83% |
| GraphSAGE | 85.89% | 81.48% | 83.63% | 0.980% | 82.54% |
| Ensemble | 93.72% | 91.37% | 92.53% | 0.448% | 86.11% |

At the validation-selected thresholds, the ensemble generated 152 fewer false positives and missed 174 more attacks than XGBoost. XGBoost had the highest overall F1. The ensemble had the highest precision, average precision and held-out F1 in this run. The small differences need additional splits before making a broader claim.

## Replay and score events

Use a second terminal in the same directory with the API running. In Windows PowerShell, replace `python` below with `.\.venv\Scripts\python.exe` or activate the environment. On Linux use `.venv/bin/python`.

```bash
python collect.py --replay 1000 --batch 25 --delay 0.5
python collect.py --file examples/flows.jsonl --context examples/context.jsonl
python collect.py --file data/collector/flows.jsonl --follow
```

The first command reopens the Kaggle corpus, repeats the pinned split and submits unlabeled test records. The second joins host and application context on `event_id` before scoring. On a fresh history, use it before the UI demo so those same IDs include their context. The third tails an existing newline-terminated collector file and starts at the beginning on restart. Provide stable IDs so repeated deliveries are ignored. Restart the reader when a file rotates.

The API accepts one flow object or 1–1,000 flows in a JSON array at `POST /api/events`. The [interactive schema](http://127.0.0.1:8000/docs) lists all fields. Duration is in seconds, byte and packet counts are directional, and the optional timestamp must include a time zone. The optional fields `sttl`, `dttl`, `sloss` and `dloss` use training medians if absent. Missing service or state maps to `-`. Unseen entities receive a type-specific graph fallback. Input labels are rejected.

- `GET /api/events?alerts=true&ranked=true&limit=50` lists the highest-risk alerts.
- `GET /api/summary` returns event counts, indexing status and a risk histogram.
- `GET /api/evaluation` returns results for the loaded model.
- `GET /health` reports the loaded model and whether indexing is configured.

An event ID is immutable in history. Duplicate requests return fresh scores but keep the first stored document. Without an ID, the service hashes the normalized record including timestamp. Provide a fixed timestamp or ID for retries. Use a separate `SIEM_DATABASE` file for a new experiment. The local file can grow with traffic.

## Add Elasticsearch and Kibana

Install Docker with Compose v2. Start from a stopped API, then run `Start.cmd --elastic` or `python launch.py --elastic`. Open [Threat monitoring](http://127.0.0.1:5601/app/dashboards#/view/hybrid-siem-overview) and select the time range of ingestion. If you started with the local console, pending events in SQLite will be indexed automatically. Search for `alert: true` or filter by `srcip`, `classification` and `risk`. The Kibana time field is ingestion time. The original event time is stored as `timestamp`.

For the optional Logstash HTTP input, start `docker compose --profile collector up -d`. Ensure `data/collector` is writable by the container user. On Linux create the directory and assign write access to the container UID before starting it. Send a flat flow as JSON to `http://127.0.0.1:8081`. Use `asset_host` for host metadata on this input. After the first file appears, run the `--follow` command above. Logstash writes a spool and the Python collector validates it. Direct REST and file inputs bypass Logstash.

Stop the containers with `docker compose --profile collector down`. The named Elasticsearch volume remains. Importing the dashboard again updates only this project's saved object IDs. If an index has been deleted, use a fresh store or an intentional replay to rebuild history.

**Lab scope.** The supplied Docker services bind to loopback and disable Elastic authentication for local development. Keep the service on a single-user machine. It has no analyst login or retention policy. For a separate secured Elasticsearch endpoint use `ES_URL`, `ES_CA` and `ES_API_KEY` in the service environment. Never commit keys, local logs or databases.

## Source map

| File | Responsibility |
|---|---|
| `dataset.py`, `audit.py` | Verify the raw files, clean records and audit partitions |
| `graph.py` | Build the training graph and train the GraphSAGE edge classifier |
| `detector.py`, `train.py` | Fit and evaluate the detectors and fusion policy |
| `events.py`, `app.py`, `collect.py` | Validate, score, explain, store and replay events |
| `indexer.py`, `kibana.py`, `compose.yaml` | Maintain the index, saved objects and local services |
| `web/` | Serve the analyst and evaluation screens |
| `test_siem.py`, `integration.py`, `ui_check.py` | Run unit, service, container and browser checks |

Run `python audit.py` to inspect the pinned files and counts without fitting. Run `python train.py --data path/to/raw --out artifacts` to use an existing verified export. Different family holdouts, such as `python train.py --hold DoS Analysis --out alternate`, are separate experiments. Set `MODEL_DIR` in both terminals to serve and replay against an alternate model.
