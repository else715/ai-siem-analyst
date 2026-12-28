"""Run with python -m unittest -v. Integration cases use the trained artifact."""
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase, skipUnless
from unittest.mock import patch, Mock

from fastapi.testclient import TestClient
import numpy as np
import pandas as pd
from pydantic import ValidationError

from app import create_app
from collect import from_file
from dataset import NUMERIC, split
from detector import operating_point
from events import Flow, Store
from indexer import Elastic

FIXTURE = json.loads(Path("examples/flows.jsonl").read_text().splitlines()[0])


class Unit(TestCase):
    def test_group_disjoint_holdout(self):
        d = pd.DataFrame([dict(FIXTURE, dur=i/100, attack_cat=cat, label=int(cat != "Normal"))
                          for i, cat in enumerate(["Normal", "Fuzzers"] * 500 +
                                                  ["Backdoors", "Shellcode"] * 50)])
        d = pd.concat([d, d], ignore_index=True)
        p = split(d)
        self.assertEqual(len(p["fit"]), len(p["edge"])+len(p["context"]))
        self.assertTrue(set(p["edge"]).isdisjoint(set(p["context"])))
        for key in ["fit", "val"]:
            self.assertTrue(set(d.iloc[p[key]].attack_cat) == {"Normal", "Fuzzers"})
            self.assertTrue(set(d.iloc[p[key]].dur).isdisjoint(d.iloc[p["test"]].dur))
        self.assertEqual(int(d.iloc[p["test"]].attack_cat.eq("Shellcode").sum()), 100)

    def test_ties_and_budget(self):
        y = np.array([1, 0, 0, 1])
        scores = np.array([.9, .9, .3, 1.])
        self.assertEqual(operating_point(y, scores, 0)[0], 1.)
        self.assertAlmostEqual(operating_point(y, scores, .5)[0], .9)

    def test_no_labels_or_invalid_values(self):
        for data in ({"label": 0}, {"attack_cat": "Normal"}, {"dur": float("inf")},
                     {"sbytes": -1}, {"srcip": "broken"}, {"sttl": 999}):
            with self.assertRaises(ValidationError):
                Flow.model_validate({**FIXTURE, **data})

    def test_context(self):
        rows = list(from_file("examples/flows.jsonl", False, "examples/context.jsonl"))
        self.assertEqual(rows[0]["user"], "demo")
        self.assertEqual(rows[0]["process"], "resolver")
        self.assertEqual(rows[0]["state"], "con")

    def test_partial_bulk_and_restart(self):
        with TemporaryDirectory() as tmp:
            db = Path(tmp) / "events.db"
            store = Store(db)
            docs = [{"event_id": str(i), "risk": .6, "alert": True} for i in range(2)]
            self.assertEqual(store.add(docs+docs), 2)
            client = Elastic("http://127.0.0.1:9200")
            client.ready = True
            client.session = Mock()
            client.session.post.return_value.json.return_value = {"items": [
                {"index": {"_id": "0", "status": 201}}, {"index": {"_id": "1", "status": 429}}]}
            with self.assertRaises(RuntimeError):
                client.flush(store)
            self.assertEqual(Store(db).recent(10, pending=True), [docs[1]])


@skipUnless(Path("artifacts/model.joblib").exists(), "Run train.py for model tests")
class Trained(TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        env = patch.dict(os.environ, {"ES_URL": ""})
        env.start()
        self.addCleanup(env.stop)
        self.app = create_app("artifacts", Path(tmp.name) / "db.sqlite")
        self.client = self.enterContext(TestClient(self.app))

    def test_live_api(self):
        c = self.client
        self.assertEqual(c.get("/").status_code, 200)
        rows = c.get("/api/examples").json()
        r = c.post("/api/events", json=rows)
        self.assertEqual(r.status_code, 200, r.text[:500])
        self.assertEqual(r.json()["inserted"], 3)
        self.assertEqual(c.post("/api/events", json=rows[0]).json()["duplicates"], 1)
        self.assertEqual(c.get("/api/summary").json()["total"], 3)
        self.assertEqual(len(c.get("/api/events?q=192.0.2.10").json()), 1)
        self.assertEqual(c.post("/api/events", json=[]).status_code, 422)
        self.assertEqual(c.post("/api/events", json={"label": 1}).status_code, 422)
        for row in c.get("/api/events?ranked=true").json():
            self.assertAlmostEqual(row["risk"], sum(m["contribution"] for m in row["evidence"].values()))
            self.assertEqual(row["alert"], row["risk"] >= row["threshold"])
            self.assertTrue(row["reason"])
        self.assertTrue(all(x["alert"] for x in c.get("/api/events?alerts=true").json()))

    def test_missing_and_new_nodes(self):
        doc = dict(FIXTURE, service="unseen-app", proto="unseen-proto", sttl=None)
        r = self.client.post("/api/events", json=doc)
        self.assertEqual(r.status_code, 200)
        scored = r.json()["decisions"][0]
        self.assertEqual(scored["reference_count"], 0)
        self.assertEqual(scored["imputed"], ["sttl"])
        self.assertTrue(0 <= scored["risk"] <= 1)

    def test_live_batch_parity(self):
        clean = [Flow.model_validate(doc).record() for doc in self.client.get("/api/examples").json()]
        offline = pd.DataFrame(clean)
        offline[NUMERIC] = offline[NUMERIC].astype("float32")
        expected = self.app.state.model.predict(offline)[0]
        for i, row in enumerate(clean):
            scored = self.client.post("/api/events", json=row).json()["decisions"][0]
            actual = [m["score"] for m in scored["evidence"].values()] + [scored["risk"]]
            np.testing.assert_allclose(actual, expected[i], atol=1e-5)

    def test_evaluation_consistency(self):
        report = self.client.get("/api/evaluation").json()
        d = report["data"]["partitions"]
        for cat in report["held_out"]:
            for k in ["fit", "val", "context", "edge"]:
                self.assertNotIn(cat, d[k])
            self.assertGreater(d["test"][cat], 0)
        self.assertAlmostEqual(sum(report["weights"].values()), 1.)
        for m in report["metrics"]["all"].values():
            self.assertEqual(m["tp"] + m["fp"] + m["tn"] + m["fn"], sum(d["test"].values()))
