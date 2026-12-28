"""Batch or follow JSONL events, or replay a sample from the reserved test split."""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import time

import requests
from pydantic import ValidationError

from dataset import FEATURES, ENTITIES, read_data, split
from events import Flow


def from_file(path, follow, context=None):
    extra = {}
    if context:
        with open(context, encoding="utf8") as stream:
            for line in stream:
                item = json.loads(line)
                extra.setdefault(item["event_id"], {}).update(
                    {k: item[k] for k in ("user", "host", "process") if k in item})
    with open(path, encoding="utf8") as stream:
        number = 0
        while True:
            pos = stream.tell()
            line = stream.readline()
            if follow and not line.endswith("\n"):
                stream.seek(pos)
                yield None
                time.sleep(.25)
                continue
            if not line:
                break
            number += 1
            try:
                doc = json.loads(line)
                if not isinstance(doc, dict):
                    raise ValueError("Object required")
                doc.update(extra.get(doc.get("event_id"), {}))
                yield Flow.model_validate(doc).record()
            except (ValueError, TypeError, ValidationError):
                print(f"Rejected malformed event on line {number}")


def test_flows(n, root=None):
    report = json.loads((Path(os.getenv("MODEL_DIR", "artifacts")) / "metrics.json").read_text(encoding="utf8"))
    d, _ = read_data(root)
    idx = split(d, report["held_out"])["test"]
    sample = d.iloc[idx].sample(n=min(n, len(idx)), random_state=report["seed"])
    for i, row in sample.iterrows():
        values = {k: row[k] for k in ENTITIES + FEATURES}
        values["event_id"] = "unsw-v1-" + str(i)
        values["timestamp"] = datetime.fromtimestamp(row.stime, tz=timezone.utc)
        values["origin"] = "Kaggle test replay"
        for key in ("sport", "dsport"):
            try:
                value = int(str(row[key]), 16 if str(row[key]).startswith("0x") else 10)
                if 0 <= value <= 65535:
                    values[key] = value
            except ValueError:
                pass
        yield Flow.model_validate(values).record()


def send(records, batch, delay, url):
    buf, count = [], 0
    with requests.Session() as client:
        def submit():
            for retry in range(4):
                try:
                    response = client.post(url, json=buf, timeout=30)
                    if response.status_code < 500:
                        break
                    response.raise_for_status()
                except requests.RequestException:
                    if retry == 3:
                        raise
                    time.sleep(2**retry)
            response.raise_for_status()
            result = response.json()
            print("Scored", len(buf), "new", result["inserted"],
                  "alerts", sum(r["alert"] for r in result["decisions"]))
            buf.clear()
            if delay:
                time.sleep(delay)
            return result["inserted"]
        for row in records:
            if row is not None:
                buf.append(row)
            if buf and (row is None or len(buf) == batch):
                count += submit()
        if buf:
            count += submit()
    return count


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    src = parser.add_mutually_exclusive_group(required=True)
    src.add_argument("--file")
    src.add_argument("--replay", type=int, help="Sample N test flows from Kaggle")
    parser.add_argument("--context", help="Host/application JSONL joined by event_id")
    parser.add_argument("--follow", action="store_true")
    parser.add_argument("--batch", type=int, default=100)
    parser.add_argument("--delay", type=float, default=0)
    parser.add_argument("--data", help="Local Kaggle v1 raw data directory")
    args = parser.parse_args()
    if not 1 <= args.batch <= 1000 or args.delay < 0:
        parser.error("Use 1 to 1000 events and a nonnegative delay")
    if args.file:
        rows = from_file(args.file, args.follow, args.context)
    else:
        if args.replay < 1 or args.follow or args.context:
            parser.error("Use a positive replay count without --follow or --context")
        rows = test_flows(args.replay, args.data)
    print("Inserted", send(rows, args.batch, args.delay, "http://127.0.0.1:8000/api/events"))
