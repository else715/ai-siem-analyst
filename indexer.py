"""Idempotent bulk writes. Confirm individual successes only."""
import json
import logging
import requests

INDEX = "hybrid-events-v1"
LOG = logging.getLogger(__name__)


def mapping():
    keyword = "event_id proto state service classification fired user host process imputed origin"
    properties = {key: {"type": "keyword"} for key in keyword.split()}
    for field, keys in {"ip": "srcip dstip", "date": "@timestamp timestamp",
                        "float": "risk threshold dur", "boolean": "alert",
                        "text": "reason", "long": "sport dsport sbytes dbytes spkts dpkts "
                        "sttl dttl sloss dloss reference_count"}.items():
        for key in keys.split():
            properties[key] = {"type": field}
    evidence = {k: {"type": "float"} for k in "raw score weight contribution threshold".split()}
    evidence["fired"] = {"type": "boolean"}
    properties["evidence"] = {"properties": {
        k: {"properties": evidence} for k in ["xgboost", "isolation_forest", "graphsage"]}}
    return {"settings": {"number_of_shards": 1, "number_of_replicas": 0},
            "mappings": {"dynamic": "strict", "properties": properties}}


class Elastic:
    def __init__(self, url, key=None, ca=True):
        self.url = url.rstrip("/") + "/" + INDEX
        self.session = requests.Session()
        self.session.verify = ca
        if key:
            self.session.headers["Authorization"] = "ApiKey " + key
        self.ready = False

    def ensure(self):
        r = self.session.head(self.url, timeout=5)
        if r.status_code == 404:
            r = self.session.put(self.url, json=mapping(), timeout=15)
        r.raise_for_status()
        self.ready = True

    def flush(self, store):
        docs = store.recent(500, pending=True)
        if not docs:
            return 0
        if not self.ready:
            self.ensure()
        lines = []
        for doc in docs:
            lines += [json.dumps({"index": {"_id": doc["event_id"]}}), json.dumps(doc)]
        response = self.session.post(self.url + "/_bulk", data="\n".join(lines) + "\n",
                                     headers={"Content-Type": "application/x-ndjson"}, timeout=20)
        if response.status_code == 404:
            self.ready = False
        response.raise_for_status()
        items = response.json()["items"]
        if len(items) != len(docs):
            raise ValueError("Incomplete Elasticsearch bulk response")
        ids = [doc["event_id"] for doc, op in zip(docs, items)
               if 200 <= op["index"]["status"] < 300 and op["index"]["_id"] == doc["event_id"]]
        store.confirm(ids)
        if len(ids) != len(docs):
            raise RuntimeError(f"{len(docs)-len(ids)} indexing operations pending retry")
        return len(ids)

    def worker(self, store, stop):
        while not stop.is_set():
            try:
                if not self.flush(store):
                    stop.wait(1.)
            except Exception as exc:
                LOG.warning("Indexing delayed (%s). Events retained in SQLite.", type(exc).__name__)
                stop.wait(5.)
