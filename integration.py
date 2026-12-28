"""Smoke-test the lab services and inspect actual indexed records."""
import json
from pathlib import Path
import time
import requests

from kibana import install, ES, KBN, BOARD, objects
from indexer import INDEX


def eventually(check, description, tries=90):
    for _ in range(tries):
        try:
            if check():
                print("Passed", description)
                return
        except requests.RequestException:
            pass
        time.sleep(2)
    raise RuntimeError("Timed out waiting for " + description)


def test_stack():
    install()
    dash = requests.get(KBN + "/api/saved_objects/dashboard/" + BOARD, timeout=20)
    dash.raise_for_status()
    panels = json.loads(dash.json()["attributes"]["panelsJSON"])
    assert len(panels) == 4
    print("Kibana saved dashboard has four panels")
    fixture = [json.loads(line) for line in Path("examples/flows.jsonl").read_text().splitlines()]
    eventually(lambda: requests.post("http://127.0.0.1:8081", json=fixture[0], timeout=5).ok,
               "Logstash HTTP ingestion")
    spool = Path("data/collector/flows.jsonl")
    eventually(lambda: spool.is_file() and spool.stat().st_size, "Logstash file output")
    captured = json.loads(spool.read_text().splitlines()[0])
    assert captured["event_id"] == fixture[0]["event_id"]
    fixture[0] = captured
    api = "http://127.0.0.1:8000"
    eventually(lambda: requests.get(api + "/health", timeout=2).ok, "API health")
    response = requests.post(api + "/api/events", json=fixture, timeout=20)
    if not response.ok:
        raise RuntimeError(response.text[:1400])
    eventually(lambda: requests.get(api + "/api/summary", timeout=5).json()["indexed"] >= len(fixture),
               "SQLite outbox confirmation", 30)
    requests.post(ES + "/" + INDEX + "/_refresh", timeout=10).raise_for_status()
    result = requests.get(ES + "/" + INDEX + "/_doc/demo-01", timeout=5).json()
    assert result["_source"]["reason"] and len(result["_source"]["evidence"]) == 3
    for chart in objects():
        if chart["type"] != "visualization":
            continue
        vis = json.loads(chart["attributes"]["visState"])
        query = json.loads(vis["params"]["spec"])["data"]["url"]["body"]
        r = requests.post(ES + "/" + INDEX + "/_search", json=query, timeout=10)
        r.raise_for_status()
        assert r.json()["aggregations"]["groups"]["buckets"]
        print("Passed query", vis["title"])


if __name__ == "__main__":
    test_stack()
